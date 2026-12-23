// The assurance panel: how this install is set up, one row per choice, each with what an attacker would need to get
// past it, the one step that would make it stronger, and whether the live state departed from what was signed.

import { z } from "zod";
import { KEY_CLASSES, type KeyClass } from "../authority/kernel/webauthn.js";
import { ECS_AUDIT_LINE } from "../model/hosting-words.js";
import { HOSTNAME_PATTERN } from "../model/hostnames.js";
import type { AssuranceRead } from "../obs/health.js";
import {
  ASSURANCE_ROWS,
  type AssuranceRowId,
  type AssuranceRowState,
  assuranceDriftCodes,
  nodeNotDedicated,
} from "../rules/selfcodes/core.js";
import type { LetterAssurance } from "../witness/courier/letter.js";

const Count = z.number().int().min(0).max(1_000_000);
const Hours = z
  .number()
  .int()
  .min(0)
  .max(24 * 366);
const KeyClassZ = z.enum(KEY_CLASSES);
// An approver's display name as the roster holds it: printable, no control or format characters, short.
const KeeperName = z.string().regex(/^[^\p{Cc}\p{Cf}\p{Zl}\p{Zp}]{1,64}$/u);

export const LICENCE_PLANS = ["watch", "defend-early", "defend", "community", "none"] as const;

export const PostureFacts = z.strictObject({
  // The day the newest posture record was signed; null before the first signature.
  signed_on: z.iso.date().nullable(),
  keepers: z
    .array(z.strictObject({ name: KeeperName, key_class: KeyClassZ, keys: z.number().int().min(1).max(64) }))
    .max(32),
  // The approvers and the weakest key at the last signed posture change.
  keepers_at_signed: Count,
  key_class_at_signed: KeyClassZ.nullable(),
  locks: z.strictObject({
    quiet_h: Hours,
    access_h: Hours,
    defend_h: Hours,
    orders_h: Hours,
    trust_h: Hours,
    critical_min: Count,
    revert_min: Count,
  }),
  confirmation: z.strictObject({
    signed: z.enum(["email", "terminal_hardware"]),
    live: z.enum(["email", "terminal_hardware"]),
  }),
  floors: z.strictObject({ authority: KeyClassZ, defend: KeyClassZ, defend_critical: KeyClassZ }),
  // Signed minimum key types that no live key meets.
  floors_unmet: Count,
  witness: z.strictObject({
    // "none": the signed ledger binds no Witness (the launch release ships none), which is posture and never a departure.
    signed: z.enum(["this_account", "separate_account", "none"]),
    live: z.enum(["this_account", "separate_account", "none"]),
    // The separate account's placement checks; null when not read.
    checks_ok: z.boolean().nullable(),
  }),
  // A live value no run has read is null, never a guess: its row says "not read" and cannot depart.
  guard: z.strictObject({
    signed: z.enum(["none", "organisation"]),
    live: z.enum(["none", "organisation"]).nullable(),
    // Warden lives in a member account of an organisation.
    member_account: z.boolean().nullable(),
  }),
  containment: z.strictObject({
    signed: z.enum(["reassertion", "organisation"]),
    live: z.enum(["reassertion", "organisation"]).nullable(),
  }),
  // Identities besides the deploy role that can change Defend's verifier or signer: a count, never their names. Null
  // when no run has read who can.
  defend_code: z.strictObject({ identities: Count, at_signed: Count }).nullable(),
  defend_baseline_absent: z.literal(true).optional(),
  records: z.strictObject({ locked: z.boolean().nullable() }),
  // Null when the ledger holds no channel set: where notices go is then not read.
  channels: z.strictObject({ email: Count, other: Count, at_signed: Count }).nullable(),
  signing: z.strictObject({
    kind: z.enum(["own_domain", "aws_assigned"]),
    host: z.string().max(253).regex(HOSTNAME_PATTERN),
  }),
  // Null when no run has read the cluster's audit log setting against the install's choice.
  audit_log: z.strictObject({ signed: z.enum(["off", "on"]), live: z.enum(["off", "on"]) }).nullable(),
  flow_logs: z.strictObject({ signed: z.enum(["on", "off"]), live: z.enum(["on", "off"]).nullable() }).optional(),
  licence: z.enum(LICENCE_PLANS).nullable(),
  node: z.strictObject({ signed_dedicated: z.boolean().nullable(), live_dedicated: z.boolean().nullable() }),
  installer_mfa: z.enum(["identity_provider", "proven"]),
  // Present, and "ecs", when Warden runs as ECS tasks: the rows with no counterpart there say so, never "not read".
  hosting: z.literal("ecs").optional(),
});
export type PostureFacts = z.infer<typeof PostureFacts>;

/** Where a step up leads: a console page, or a command to run. Closed: never a link the facts made. */
export type StepUpOpens =
  | {
      readonly kind: "page";
      readonly href: "/keepers" | "/passkeys" | "/settings" | "/settings#your-passkeys";
      readonly label: string;
    }
  | { readonly kind: "command"; readonly command: string };

export interface StepUp {
  readonly text: string;
  readonly opens: StepUpOpens | null;
}

export interface AssuranceRow {
  readonly id: AssuranceRowId;
  readonly label: string;
  // A closed token: the row's value in one word, for the CLI, the ledger and tests.
  readonly value: string;
  // The signed record's day, or null for an install fact or a row never signed.
  readonly since: string | null;
  readonly attacker_needs: string;
  readonly step_up: StepUp | null;
  readonly drift: boolean;
  // Present, and true, when the row's live state was not read: it cannot have departed, and it is not "as signed".
  readonly unread?: true;
}

export const ROW_LABELS: Readonly<Record<AssuranceRowId, string>> = {
  keys: "Keys",
  clone_detection: "Copied passkeys",
  keepers: "Approvers",
  locks: "Waiting periods",
  critical_confirmation: "Confirming a critical act",
  floors: "Minimum key type",
  witness: "Watchdog",
  guard: "Organization policy",
  containment_hold: "Keeping a containment in place",
  defend_code: "Who can change Defend's code",
  records_kept: "Records kept",
  notice_channels: "Where notices go",
  signing_page_name: "Signing page address",
  cluster_audit_log: "Cluster audit log",
  flow_logs: "Network sensor",
  licence: "License",
  node: "Scanner nodes",
  installer_mfa: "Installer sign-in",
};

const KEYS_PAGE = { kind: "page", href: "/keepers", label: "Approvers" } as const;
// The approvers' passkeys this panel counts are the ledger's: Settings › People › Your passkeys adds one.
const PASSKEYS_PAGE = { kind: "page", href: "/settings#your-passkeys", label: "Your passkeys" } as const;
const CONFIG_PAGE = { kind: "page", href: "/settings", label: "Settings" } as const;

const CLASS_SHORT: Readonly<Record<KeyClass, string>> = {
  synced: "synced passkey",
  device_bound: "passkey on one device",
  attested_hardware: "hardware key",
};
const CLASS_NEEDS: Readonly<Record<KeyClass, (name: string) => string>> = {
  synced: (n) => `To sign as ${n}, someone needs their password-manager account and a device it runs on.`,
  device_bound: (n) => `To sign as ${n}, someone needs that device and its unlock.`,
  attested_hardware: (n) => `To sign as ${n}, someone needs that key itself and its PIN.`,
};

const UNREAD_NEEDS = "Not read. Warden has not read this from the account, so it says nothing about it.";

const rank = (c: KeyClass): number => KEY_CLASSES.indexOf(c);
const weakest = (classes: readonly KeyClass[]): KeyClass | null =>
  classes.length === 0 ? null : classes.reduce((a, b) => (rank(b) < rank(a) ? b : a));
const n = (v: number, one: string, many = `${one}s`): string => `${v} ${v === 1 ? one : many}`;
const hours = (h: number): string => n(h, "hour");

const STEP_SPARE: StepUp = {
  text: "Add a spare passkey on another device: losing one is no longer a seven-day recovery. If a copy of your passkey is used, the spare can revoke it, unless the copy is used to revoke the spare first; the mail of every signature is how you find out.",
  opens: PASSKEYS_PAGE,
};
const STEP_HARDWARE: StepUp = {
  text: "Add a hardware key and raise the minimum key type: signing then needs the key itself and its PIN, and copies are detected.",
  opens: PASSKEYS_PAGE,
};
const STEP_SECOND_KEEPER: StepUp = {
  text: "Add a second approver: dangerous changes then need you both instead of waiting, and someone who copies one passkey cannot make a dangerous change alone. A second approver takes effect 72 hours after you confirm them, unless you invited them at setup.",
  opens: KEYS_PAGE,
};
const STEP_ORG_ONE_ACCOUNT: StepUp = {
  text: "An organization helps only if Warden and your workloads live in a member account, not in the account that creates the organization.",
  opens: null,
};
const STEP_ORG_MEMBER: StepUp = {
  text: "Add the organization policy with Warden in a member account: only the management account is then above Warden.",
  opens: null,
};

// On ECS the cluster audit log and the dedicated node group have no counterpart. The two rows say what stands there
// instead, so a keeper never reads "not read" as a read that failed (src/model/hosting-words.ts has the shared lines).
const ECS_AUDIT_ROW = {
  label: "Record of changes to Warden's runtime",
  needs: `${ECS_AUDIT_LINE} A task definition, service or task of Warden's registered, changed, started, stopped or entered by anybody but the install service or the scan schedule pages within minutes. An account administrator can still start a changed task before that page.`,
} as const;
const ECS_NODE_ROW = {
  label: "Where the scanner runs",
  needs:
    "Fargate runs each task on its own, so the scanner shares no node with your workloads. Fargate makes no attestation claim.",
} as const;

/** The panel's rows, in the fixed order, then the two posture rows of 9.2. */
export function assuranceOf(f: PostureFacts): AssuranceRow[] {
  const signed = f.signed_on;
  const live = weakest(f.keepers.map((k) => k.key_class));
  const keyLines =
    f.keepers.length === 0
      ? "No approver has a key yet."
      : f.keepers.map((k) => `${k.name}: ${CLASS_SHORT[k.key_class]}. ${CLASS_NEEDS[k.key_class](k.name)}`).join(" ");
  const spare = f.keepers.some((k) => k.keys > 1);
  const allHardware = live === "attested_hardware";
  const solo = f.keepers.length <= 1;
  const L = f.locks;

  const ecs = f.hosting === "ecs";
  const rows: AssuranceRow[] = [];
  const add = (
    id: AssuranceRowId,
    value: string,
    since: string | null,
    needs: string,
    step: StepUp | null,
    drift = false,
  ) => rows.push({ id, label: ROW_LABELS[id], value, since, attacker_needs: needs, step_up: step, drift });
  const addUnread = (id: AssuranceRowId, since: string | null, value = "unknown") =>
    rows.push({
      id,
      label: ROW_LABELS[id],
      value,
      since,
      attacker_needs: UNREAD_NEEDS,
      step_up: null,
      drift: false,
      unread: true,
    });

  add(
    "keys",
    live ?? "none",
    signed,
    keyLines,
    allHardware ? null : spare ? STEP_HARDWARE : STEP_SPARE,
    f.key_class_at_signed !== null && (live === null || rank(live) < rank(f.key_class_at_signed)),
  );
  add(
    "clone_detection",
    allHardware ? "detected" : "not_detected",
    signed,
    allHardware
      ? "A copied hardware key is detected: every key reports a count, and a count that goes back is refused."
      : "Warden cannot tell a copy of a synced passkey from the original. Its protection is the password-manager account.",
    allHardware ? null : STEP_HARDWARE,
  );
  add(
    "keepers",
    solo ? "one" : "several",
    signed,
    solo
      ? "One approver. Dangerous changes wait instead of needing a second person. You are told at once and can cancel."
      : `${f.keepers.length} approvers. Dangerous changes need two of you instead of waiting, so one copied passkey cannot make one alone.`,
    solo ? STEP_SECOND_KEEPER : null,
    f.keepers.length < f.keepers_at_signed,
  );
  add(
    "locks",
    solo ? "waiting" : "approvals",
    signed,
    `Quieting ${hours(L.quiet_h)}. Access, people and keys ${hours(L.access_h)}. Defend settings ${hours(L.defend_h)}. Orders ${hours(L.orders_h)}, then a day of rehearsal. Trust, model, egress ${hours(L.trust_h)}. Critical acts ${n(L.critical_min, "minute")}, early reverts ${L.revert_min}.`,
    solo ? STEP_SECOND_KEEPER : null,
  );
  add(
    "critical_confirmation",
    f.confirmation.live,
    signed,
    f.confirmation.live === "email"
      ? "By e-mail. A critical Defend act needs your passkey and the four words Warden mails you. A page that lies about what you sign fails, unless you confirm words from a mail describing a different act."
      : "In the terminal with a hardware key. The second rendering shares nothing with your browser or mail.",
    f.confirmation.live === "email"
      ? {
          text: "Use the terminal with a hardware key: the second rendering then shares nothing with your browser or mail.",
          opens: { kind: "command", command: "warden authority sign-offline <body>" },
        }
      : null,
    f.confirmation.signed === "terminal_hardware" && f.confirmation.live !== "terminal_hardware",
  );
  const allSynced = [f.floors.authority, f.floors.defend, f.floors.defend_critical].every((c) => c === "synced");
  add(
    "floors",
    allSynced ? "any" : "raised",
    signed,
    allSynced
      ? "Every passkey may sign everything."
      : `Changes to approvals need a ${CLASS_SHORT[f.floors.authority]} or stronger; Defend settings a ${CLASS_SHORT[f.floors.defend]}; critical Defend acts a ${CLASS_SHORT[f.floors.defend_critical]}.`,
    allSynced
      ? { text: "Raise the minimum key type: those decisions then need a key of that type.", opens: CONFIG_PAGE }
      : null,
    f.floors_unmet > 0,
  );
  const w = f.witness;
  // A row for the Witness only when the ledger binds one: this release's setup binds none, so an install shows no
  // row for a checker it does not have.
  if (w.signed !== "none" || w.live !== "none")
    add(
      "witness",
      w.live,
      signed,
      w.live === "separate_account"
        ? "In its own account. Silencing it needs administrator rights in both accounts."
        : w.live === "this_account"
          ? "In this account. An administrator of this account can silence it. They cannot rewrite what it recorded, and the silencing stays in event history for 90 days."
          : "No Watchdog is in place. Nothing outside Warden notices if it is stopped.",
      w.live === "separate_account"
        ? null
        : {
            text: "Move the Watchdog to a separate account: silencing it then needs administrator rights in both.",
            opens: null,
          },
      (w.signed === "separate_account" && (w.live !== "separate_account" || w.checks_ok === false)) ||
        (w.signed === "this_account" && w.live === "none"),
    );
  const g = f.guard;
  if (g.live === null && g.member_account === true)
    add("guard", "management_account", null, "Read from the organization's management account.", null);
  else if (g.live === null) addUnread("guard", signed);
  else
    add(
      "guard",
      g.live,
      signed,
      g.live === "organisation"
        ? "The organization policy is on: only the management account is above Warden."
        : "None (no organization). An administrator of this account can change Warden's roles; Warden notices within minutes unless they also stop its alarms, and event history still shows it.",
      g.live === "organisation" ? null : g.member_account === true ? STEP_ORG_MEMBER : STEP_ORG_ONE_ACCOUNT,
      g.signed === "organisation" && g.live !== "organisation",
    );
  if (f.containment.live === null) addUnread("containment_hold", signed);
  else
    add(
      "containment_hold",
      f.containment.live,
      signed,
      f.containment.live === "organisation"
        ? "Kept in place by the organization policy: nobody below the management account can undo a containment."
        : "Warden puts it back. Someone with IAM rights here can undo a containment until CloudTrail shows who did, at most 15 minutes; each undo pages.",
      f.containment.live === "organisation"
        ? null
        : {
            text: "Possible only with Warden in a member account under an organization, as for the organization policy.",
            opens: null,
          },
      f.containment.signed === "organisation" && f.containment.live !== "organisation",
    );
  const d = f.defend_code;
  if (d === null) addUnread("defend_code", signed, f.defend_baseline_absent ? "no_baseline" : "unknown");
  else
    add(
      "defend_code",
      d.identities === 0 ? "deploy_only" : "others",
      signed,
      d.identities === 0
        ? "Only the deploy role can change Defend's verifier or signer. Code signing stops identities that may change code but not its signing settings."
        : `${n(d.identities, "identity", "identities")} besides the deploy role can change Defend's verifier or signer. Each is above Defend in this account. Code signing stops identities that may change code but not its signing settings.`,
      d.identities === 0
        ? null
        : {
            text: "Narrow these identities, or move Warden to a member account under the organization policy.",
            opens: null,
          },
      d.identities > d.at_signed,
    );
  if (f.records.locked === null) addUnread("records_kept", null);
  else
    add(
      "records_kept",
      f.records.locked ? "locked" : "unlocked",
      null,
      f.records.locked
        ? "The run and Defend records in the state bucket are under a compliance lock: nobody can delete them early, the root user included. The ledger's own lock is not read here."
        : "The state bucket's compliance lock is not in place: an administrator could delete the run and Defend records.",
      null,
      !f.records.locked,
    );
  const c = f.channels;
  const channels = c === null ? 0 : c.email + c.other;
  if (c === null) addUnread("notice_channels", null);
  else
    add(
      "notice_channels",
      channels <= 1 ? "one" : "several",
      signed,
      channels === 0
        ? "No notice channel is in place: alarms go nowhere."
        : channels === 1 && c.email === 1
          ? "One e-mail address. Whoever controls it can hide notices. If it also recovers your password manager, one account holds both."
          : `${n(channels, "channel")}. One lost or taken address no longer hides alarms.`,
      channels <= 1
        ? {
            text: "Add a second channel at another provider, or the AWS console app on your phone: one lost or taken address no longer hides alarms.",
            opens: null,
          }
        : null,
      channels < c.at_signed,
    );
  add(
    "signing_page_name",
    f.signing.kind,
    null,
    f.signing.kind === "own_domain"
      ? `Your domain (${f.signing.host}). Whoever controls your DNS zone can point the signing page elsewhere; critical acts still need the mailed words.`
      : `An AWS-assigned name (${f.signing.host}). Losing that resource means starting approvals over.`,
    f.signing.kind === "own_domain"
      ? null
      : { text: "Use your own domain: starting approvals over moves the signing address.", opens: null },
  );
  const audit = f.audit_log;
  if (ecs)
    rows.push({
      id: "cluster_audit_log",
      label: ECS_AUDIT_ROW.label,
      value: "ecs_record",
      since: null,
      attacker_needs: ECS_AUDIT_ROW.needs,
      step_up: null,
      drift: false,
    });
  else if (audit === null) addUnread("cluster_audit_log", signed);
  else
    add(
      "cluster_audit_log",
      audit.live,
      signed,
      audit.live === "on"
        ? "On. A deleted admission policy is seen in minutes, and every Kubernetes act has the API server's own record."
        : "Off, chosen at install. A cluster administrator who deletes an admission policy is caught by the hourly install check, and Kubernetes acts are proven by read-back only.",
      audit.live === "on"
        ? null
        : {
            text: "Turn it on (the cost is shown first): minutes instead of an hour, and the API server's own record for every Kubernetes act.",
            opens: CONFIG_PAGE,
          },
      audit.signed === "on" && audit.live !== "on",
    );
  if (f.flow_logs !== undefined) {
    const { signed: wanted, live } = f.flow_logs;
    if (live === null) addUnread("flow_logs", signed);
    else
      add(
        "flow_logs",
        live,
        signed,
        `The hub stack holds ${live}. The signed value is ${wanted}.`,
        null,
        live !== wanted,
      );
  }
  if (f.licence === null) addUnread("licence", null);
  else add("licence", f.licence, null, LICENCE_WORDS[f.licence], null);
  if (ecs)
    rows.push({
      id: "node",
      label: ECS_NODE_ROW.label,
      value: "fargate",
      since: null,
      attacker_needs: ECS_NODE_ROW.needs,
      step_up: null,
      drift: false,
    });
  else if (f.node.live_dedicated === null) addUnread("node", signed);
  else
    add(
      "node",
      f.node.live_dedicated === true ? "dedicated" : "shared",
      signed,
      f.node.live_dedicated === true
        ? "The scanner runs on its own nodes."
        : "The scanner shares nodes with your workloads. A container that escapes on those nodes lands beside the scanner's read access.",
      f.node.live_dedicated === true
        ? null
        : { text: "Give Warden a private node group, as the install guide's node step describes.", opens: null },
      nodeNotDedicated({ signed_dedicated: f.node.signed_dedicated, live_dedicated: f.node.live_dedicated }),
    );
  add(
    "installer_mfa",
    f.installer_mfa,
    null,
    f.installer_mfa === "proven"
      ? "The installer signed in with MFA, and AWS recorded it."
      : "Installer sign-in: MFA is your identity provider's job. Warden cannot see it from a role or single sign-on.",
    null,
  );
  return rows;
}

const LICENCE_WORDS: Readonly<Record<(typeof LICENCE_PLANS)[number], string>> = {
  watch: "Watch. Warden keeps watching in every licence state.",
  community: "Watch. Warden keeps watching in every licence state.",
  "defend-early": "Defend.",
  defend: "Defend.",
  none: "No licence is installed. Warden keeps watching; changes need a licence.",
};

/** The facts, parsed, or null: anything that is not exactly the declared shape is "not read". */
export function parsePosture(raw: unknown): PostureFacts | null {
  const r = PostureFacts.safeParse(raw);
  return r.success ? r.data : null;
}

/** The drift the health check reads: each row's id and whether it departed, never its value. */
export function driftRead(rows: readonly AssuranceRow[]): AssuranceRead {
  return { rows: rows.map((r): AssuranceRowState => ({ id: r.id, drift: r.drift })) };
}

/** ASSURANCE_DRIFT for the drifted rows with no code of their own. */
export function driftCodes(rows: readonly AssuranceRow[]) {
  return assuranceDriftCodes(driftRead(rows).rows);
}

/** The daily letter's one line (LetterAssurance), or null before the first signature. */
export function letterAssuranceOf(f: PostureFacts): LetterAssurance | null {
  const live = weakest(f.keepers.map((k) => k.key_class));
  if (f.signed_on === null || live === null) return null;
  return {
    keepers: f.keepers.length,
    key_class: live,
    organisation_guard: f.guard.live === null ? null : f.guard.live === "organisation",
    signed_on: f.signed_on,
  };
}

/**
 * What the panel says about departures, in one or two sentences. "Every row is as signed" is said only when every row's
 * live state was read; a row that was not read is named, never counted as one that did not depart.
 */
export function summaryLines(rows: readonly AssuranceRow[]): string[] {
  const drifted = rows.filter((r) => r.drift);
  const unread = rows.filter((r) => r.unread === true);
  const out: string[] = [];
  if (drifted.length > 0) {
    out.push(`${n(drifted.length, "row")} departed from what was signed: ${drifted.map((r) => r.label).join(", ")}.`);
  } else if (unread.length === 0 && !rows.some((row) => row.value === "management_account")) {
    out.push("Every row is as signed.");
  } else {
    out.push("No row that was read departed from what was signed.");
  }
  if (unread.length > 0) out.push(`${n(unread.length, "row")} not read: ${unread.map((r) => r.label).join(", ")}.`);
  return out;
}

/** The panel as plain lines: `warden assurance` and the setup closing card. Drifted rows say so first. */
export function assuranceText(rows: readonly AssuranceRow[]): string[] {
  const out: string[] = [];
  out.push(...summaryLines(rows));
  for (const r of rows) {
    out.push("");
    out.push(`${r.label}${r.drift ? " (departed from what was signed)" : r.unread === true ? " (not read)" : ""}`);
    out.push(`  ${r.attacker_needs}`);
    if (r.step_up !== null) {
      const opens =
        r.step_up.opens === null
          ? ""
          : r.step_up.opens.kind === "command"
            ? ` Run: ${r.step_up.opens.command}`
            : ` Console: ${r.step_up.opens.href}`;
      out.push(`  Step up: ${r.step_up.text}${opens}`);
    }
  }
  return out;
}

export { ASSURANCE_ROWS };
