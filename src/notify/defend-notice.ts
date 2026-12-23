// The notice for a waiting `defend.enable` (-8, 4.13 rule 4; v1-18kd review 4). The mail gate refuses twelve digits in
// a row and long hex runs in any mail but a confirmation, so an account is named by its last four digits and the keyset
// by its seal words.

import type { CarriedDefend, HoldMode } from "../authority/kernel/genesiscarry.js";
import { seal, sealText } from "../authority/kernel/seal.js";
import { type MailDraft, wrapWords } from "../witness/courier/mail.js";
import { DEFEND_WORDS } from "./words.js";

const CLASS_WORDS: Readonly<Record<string, string>> = {
  identity: "identity",
  contain: "containment",
  exposure: "exposure",
};

/** A waiting `defend.enable` the notice names: its ledger position and the fields it carries. */
export interface DefendEnableNotice {
  readonly seq: number;
  readonly defend: CarriedDefend;
}

const account = (id: string): string => `the account ending ${id.slice(-4)}`;

/** An IAM role or user ARN as "role/Name in the account ending 1234". */
function identity(arn: string): string {
  const parts = arn.split(":");
  return `${parts.slice(5).join(":")} in ${account(parts[4] ?? "")}`;
}

/** An EKS cluster ARN as "cluster name in region, the account ending 1234". */
function cluster(arn: string): string {
  const parts = arn.split(":");
  const name = (parts[5] ?? "").replace(/^cluster\//, "");
  return `${name} in ${parts[3] ?? ""}, ${account(parts[4] ?? "")}`;
}

function hold(h: HoldMode): string {
  return h.mode === "account"
    ? DEFEND_WORDS.holdAccount(account(h.account_id))
    : DEFEND_WORDS.holdOrganisation(account(h.account_id), h.policy_ids.hold, h.policy_ids.hub, h.policy_ids.sts);
}

const list = (xs: readonly string[]): string => (xs.length === 0 ? "none" : xs.join("; "));
const count = (n: number, one: string, many: string): string => `${Math.max(0, Math.trunc(n))} ${n === 1 ? one : many}`;

const HEAD = (seq: number): string => `${DEFEND_WORDS.head(Math.max(0, Math.trunc(seq)))} ${DEFEND_WORDS.listed}`;
const FOOT = DEFEND_WORDS.foot;

/** The full notice: every Defend field the waiting record carries. */
export function defendEnableNotice(n: DefendEnableNotice): MailDraft {
  const d = n.defend;
  const keyset = seal(d.release_keyset_sha256);
  const other = Object.keys(d.settings.other).sort();
  const lines = [
    ...wrapWords(HEAD(n.seq)),
    "",
    ...wrapWords(`Kinds of action: ${d.classes.map((c) => CLASS_WORDS[c] ?? "unknown").join(", ")}.`),
    ...wrapWords(`Accounts: ${list(d.scope.accounts.map(account))}.`),
    ...wrapWords(`Clusters: ${list(d.scope.clusters.map(cluster))}.`),
    ...d.hold.flatMap((h) => wrapWords(`Hold: ${hold(h)}.`)),
    ...wrapWords(`Release keyset: ${keyset === null ? "not a sha256" : sealText(keyset)}.`),
    ...wrapWords(`Emergency access identities: ${list(d.settings.breakglass.map((b) => identity(b.arn)))}.`),
    ...wrapWords(`Other settings signed: ${other.length === 0 ? "none" : other.join(", ")}.`),
    "",
    ...wrapWords(FOOT),
  ];
  return { subject: DEFEND_WORDS.subject, lines };
}

/** The notice in fixed words and counts, sent when the mail gate refuses the full one. */
export function defendEnableNoticeShort(n: DefendEnableNotice): MailDraft {
  const d = n.defend;
  const lines = [
    ...wrapWords(HEAD(n.seq).replace(DEFEND_WORDS.listed, "")),
    "",
    ...wrapWords(
      DEFEND_WORDS.short(
        count(d.scope.accounts.length, "account", "accounts"),
        count(d.scope.clusters.length, "cluster", "clusters"),
        count(d.settings.breakglass.length, "emergency access identity", "emergency access identities"),
      ),
    ),
    "",
    ...wrapWords(FOOT),
  ];
  return { subject: DEFEND_WORDS.subject, lines };
}
